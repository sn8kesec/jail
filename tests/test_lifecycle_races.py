"""Lifecycle races. Each interleaving test forces one ordering with events, against a fake engine, and asserts
the final registration, container, saved switch and process state. Locks are real file locks; a lock that isn't
granted within LIMIT seconds fails the test instead of hanging the suite."""
import fcntl
import importlib
import json
import os
import runpy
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
LIMIT = 10  # seconds before a lock wait counts as a deadlock
MODULES = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy',
           'doctor', 'relay')


def done(value=''):
    return SimpleNamespace(returncode=0, stdout=value, stderr='')


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    saved = {n: sys.modules.pop(n) for n in MODULES if n in sys.modules}
    loaded = SimpleNamespace(**{n: importlib.import_module(n) for n in MODULES})
    contention_hooks = []
    loaded._contention_hooks = contention_hooks

    def hold(path):  # paths.hold, failing after LIMIT seconds
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock = open(path, 'a')
        deadline = time.monotonic() + LIMIT
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return lock
            except BlockingIOError:
                for hook in list(contention_hooks):
                    hook(path)
                if time.monotonic() > deadline:
                    lock.close()
                    raise TimeoutError(f'deadlock: {path} not granted in {LIMIT}s') from None
                time.sleep(0.002)
    monkeypatch.setattr(loaded.paths, 'hold', hold)
    monkeypatch.setattr(loaded.jail_env, 'hold', hold)
    yield loaded
    for n in MODULES:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def wait_until_blocked_or_done(jail, actor):
    """Start `actor` and wait until it blocks on hold() or finishes."""
    ready = threading.Event()
    real_set = actor.finished.set

    def on_block(path):
        if threading.current_thread() is actor:
            ready.set()

    def on_finish():
        real_set()
        ready.set()

    actor.finished.set = on_finish
    jail._contention_hooks.append(on_block)
    try:
        actor.start()
        assert ready.wait(LIMIT), 'actor neither blocked on lock nor finished'
    finally:
        jail._contention_hooks.remove(on_block)


@pytest.fixture
def real_project(project):
    return Path(os.path.realpath(project))  # the spelling every entry point resolves to


class Actor(threading.Thread):
    """A thread that keeps its exception and says when it finished."""

    def __init__(self, target, *args):
        super().__init__(daemon=True)
        self.work, self.args, self.error, self.finished = target, args, None, threading.Event()

    def run(self):
        try:
            self.work(*self.args)
        except BaseException as exc:  # noqa: BLE001 - re-raised by result()
            self.error = exc
        finally:
            self.finished.set()

    def result(self):
        self.join(LIMIT)
        assert not self.is_alive(), 'actor still running: deadlock'
        if self.error:
            raise self.error


def policy_hosts(folder):
    return {row['host'] for row in json.loads((folder / 'policy.json').read_text())['destinations']}


# ---- the project lock -------------------------------------------------------------------------------

def test_the_project_lock_counts_up_in_its_own_thread_and_blocks_others(jail, real_project, monkeypatch):
    env = jail.jail_env
    blocked = threading.Event()
    flock = fcntl.flock

    def observe_contention(file, flags):
        try:
            return flock(file, flags)
        except BlockingIOError:
            blocked.set()
            raise

    monkeypatch.setattr(fcntl, 'flock', observe_contention)

    def hold_project():
        with env.project_lock(real_project):
            pass

    with env.project_lock(real_project):
        with env.project_lock(real_project):  # a step taking it again inside a command that holds it
            pass
        other = Actor(hold_project)
        other.start()
        assert blocked.wait(LIMIT)
        assert not other.finished.is_set()
    other.result()


# ---- temporary relays and jail net deny -------------------------------------------------------------

class Temp:
    """`jail claude <project> --temp` in this thread, with the real start_relay and stop_relay against a fake engine.
    on_wait(temp) runs on each wait for the container and returns True to let it exit."""

    def __init__(self, jail, monkeypatch, project, on_wait=lambda temp: True):
        self.jail, self.project, self.on_wait, self.running, self.folder = jail, project, on_wait, False, None
        self.commands = []
        self.routes = []
        self.volumes = set()
        launcher = jail.launcher
        for name in ('engine', 'ensure_image'):
            monkeypatch.setattr(launcher, name, lambda *a, **k: None)
        monkeypatch.setattr(launcher, 'limits', lambda: {'memory': 1 << 30, 'pids': 64})
        monkeypatch.setattr(launcher, 'docker', self.docker)
        monkeypatch.setattr(jail.policy, 'pin_engine', lambda engine: ('mac', 'mac'))
        monkeypatch.setattr(jail.podman, 'default_route', lambda podman: ('--connection', 'mac'))
        monkeypatch.setattr(launcher.subprocess, 'Popen', self.popen)
        self.monkeypatch = monkeypatch

    def docker(self, *args, check=True, **kw):
        args = tuple(map(str, args))
        self.commands.append(args)
        self.routes.append(self.jail.podman.command_prefix()[1:])
        if args[:2] == ('volume', 'exists'):
            return subprocess.CompletedProcess(args, int(args[-1] not in self.volumes))
        if args[:2] == ('volume', 'create'):
            assert args[-1] not in self.volumes
            self.volumes.add(args[-1])
        if args[:2] == ('volume', 'rm'):
            self.volumes.remove(args[-1])
        if args[:2] in (('container', 'exists'), ('network', 'exists')):
            return subprocess.CompletedProcess(args, 1)
        if args[:2] == ('network', 'inspect'):
            return done(json.dumps([{'subnets': [{'subnet': '10.89.0.0/24'}]}]))
        if args[:1] == ('inspect',):
            net = args[1].removesuffix('-relay') + '-net'
            return done(json.dumps([{'NetworkSettings': {'Networks': {net: {'IPAddress': '10.89.0.2'}}}}]))
        if args[:2] == ('ps', '-q') and '-temp-' in args[-1] and self.running:
            return done(args[-1].removeprefix('name=^').removesuffix('$'))
        return done()

    def popen(self, command, **kw):
        temp = self
        temp.running, temp.argv = True, command
        temp.folder = next((self.jail.paths.data_dir() / 'sessions').iterdir())

        class Child:
            def poll(self):
                return None

            def send_signal(self, signum):
                pass

            def kill(self):
                pass

            def wait(self, timeout=None):
                if temp.on_wait(temp):
                    return 0
                time.sleep(0.005)
                raise subprocess.TimeoutExpired(command, timeout)
        return Child()

    def run(self, *args):
        self.monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(self.project), '--temp', *args])
        return self.jail.launcher.main()


def deny(jail, project, host='pypi.org'):
    jail.policy.deny(project, host)
    jail.network.refresh_policy(project)


def test_a_deny_during_a_temporary_relays_startup_reaches_that_relay(jail, monkeypatch, real_project):
    """The deny comes after the relay compiled its policy but before its project file exists, where a refresh
    used to skip the folder and leave the old allow in force for the whole session."""
    seen, actor = {}, None
    real_write = jail.policy.write_atomic

    def write_atomic(path, text, mode=0o600):
        nonlocal actor
        if path.name == 'project' and 'sessions' in path.parts and actor is None:
            actor = Actor(deny, jail, real_project)
            wait_until_blocked_or_done(jail, actor)  # before the fix the deny finished here
        return real_write(path, text, mode)
    monkeypatch.setattr(jail.policy, 'write_atomic', write_atomic)

    def on_wait(temp):
        if not actor.finished.is_set():
            return False
        seen['hosts'] = policy_hosts(temp.folder)
        return True
    assert Temp(jail, monkeypatch, real_project, on_wait).run() == 0
    actor.result()
    assert 'pypi.org' not in seen['hosts'] and 'github.com' in seen['hosts']


def test_a_deny_while_a_temporary_session_runs_is_not_blocked(jail, monkeypatch, real_project):
    seen = {}

    def on_wait(temp):
        actor = Actor(deny, jail, real_project)
        actor.start()
        seen['blocked'] = not actor.finished.wait(LIMIT / 2)
        actor.result()
        seen['hosts'] = policy_hosts(temp.folder)
        return True
    assert Temp(jail, monkeypatch, real_project, on_wait).run() == 0
    assert seen == {'blocked': False, 'hosts': seen['hosts']} and 'pypi.org' not in seen['hosts']


@pytest.mark.parametrize('flags, mode', [((), 'open'), (('--network', 'relay'), 'relay')])
def test_a_temporary_relay_runs_in_the_selected_mode_and_keeps_it_through_a_deny(jail, monkeypatch, real_project, flags, mode):
    config = jail.config.path()
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text('version = 1\n[profiles.default]\nnetwork_mode = "open"\n')
    seen = []

    def on_wait(temp):
        for step in (lambda: None, lambda: deny(jail, real_project)):
            step()
            seen.append(json.loads((temp.folder / 'policy.json').read_text()))
        return True
    temp = Temp(jail, monkeypatch, real_project, on_wait)
    assert temp.run(*flags) == 0
    assert [p['mode'] for p in seen] == [mode, mode]
    assert seen[1]['denies'] == [{'host': 'pypi.org', 'port': 443}]
    relay = next(c for c in temp.commands if c[0] == 'run')
    assert ('--log' in relay) == (mode == 'open')


def test_a_temporary_run_that_waited_out_a_rollback_is_refused(jail, monkeypatch, real_project):
    monkeypatch.setattr(jail.jail_env, 'installed', lambda root: True)
    monkeypatch.setattr(jail.jail_env, 'current_name', lambda: 'older')
    temp = Temp(jail, monkeypatch, real_project)
    with pytest.raises(ValueError, match='controller changed; rerun'):
        temp.run()
    assert not temp.running and not any(c[0] == 'run' for c in temp.commands)


def test_a_deny_waits_for_this_projects_temporary_teardown(jail, monkeypatch, real_project):
    """A refresh never publishes into a session folder its teardown is removing."""
    seen, real_stop = {}, jail.launcher.stop_relay

    def stop_relay(session):
        seen['actor'] = actor = Actor(deny, jail, real_project)
        wait_until_blocked_or_done(jail, actor)
        seen['during'] = actor.finished.is_set()
        real_stop(session)
    monkeypatch.setattr(jail.launcher, 'stop_relay', stop_relay)
    assert Temp(jail, monkeypatch, real_project).run() == 0
    seen['actor'].result()
    assert seen['during'] is False


def test_temporary_relay_is_removed_if_the_project_moves(jail, monkeypatch, real_project, capsys):
    def move_project(temp):
        real_project.rename(real_project.with_name('moved-project'))
        return True

    temp = Temp(jail, monkeypatch, real_project, move_project)
    assert temp.run() == 0
    assert not temp.folder.exists()
    assert 'cleanup step failed' not in capsys.readouterr().err
    # Every command, from the first launch probe to the last cleanup, goes to the engine that got the relay.
    assert all(r == ['--connection', 'mac'] for r in temp.routes) and temp.argv[1:3] == ['--connection', 'mac']
    assert jail.podman._ENGINE_ROUTE.get() is None


def test_temporary_run_rechecks_workspace_contents_under_the_gate(jail, monkeypatch, real_project):
    gate = jail.launcher.launch_gate

    def changed_workspace(*args, **kwargs):
        guard = gate(*args, **kwargs)
        os.mkfifo(real_project / 'added-during-launch')
        return guard

    monkeypatch.setattr(jail.launcher, 'launch_gate', changed_workspace)
    temp = Temp(jail, monkeypatch, real_project)
    with pytest.raises(ValueError, match='Workspace contains a socket, FIFO or device'):
        temp.run()
    assert not temp.running
    assert not any(cmd[:2] in (('volume', 'create'), ('network', 'create')) for cmd in temp.commands)


@pytest.mark.parametrize('changed', ['directory contents', 'directory identity', 'file became a directory'])
def test_temporary_run_rechecks_a_read_only_input_before_mounting(jail, monkeypatch, real_project, tmp_path, changed):
    source = (tmp_path / 'source').resolve()
    if changed == 'file became a directory':
        source.touch()
    else:
        source.mkdir()
    launcher = jail.launcher
    start_relay = launcher.start_relay

    def relay_then_change(*args):
        result = start_relay(*args)
        if changed == 'directory contents':
            os.mkfifo(source / 'unsafe')
        elif changed == 'directory identity':
            source.rename(source.with_name('old-source'))
            source.mkdir()
        else:
            source.unlink()
            source.mkdir()
        return result

    monkeypatch.setattr(launcher, 'start_relay', relay_then_change)
    temp = Temp(jail, monkeypatch, real_project)
    match = {
        'directory contents': 'Workspace contains a socket, FIFO or device',
        'directory identity': 'was replaced after Jail checked it',
        'file became a directory': 'must still be a regular file',
    }[changed]
    with pytest.raises(ValueError, match=match):
        temp.run('--input', str(source))
    assert not temp.running
    assert any(cmd[0] == 'rm' and cmd[-1].endswith('-relay') for cmd in temp.commands)
    assert list((jail.paths.data_dir() / 'sessions').iterdir()) == []
    assert not temp.volumes


def test_temporary_launch_keeps_existing_home_after_a_late_refusal(jail, monkeypatch, real_project):
    temp = Temp(jail, monkeypatch, real_project)
    home = 'jail-0123456789abcdef0123-home'
    temp.volumes.add(home)

    def docker(*args, **kwargs):
        result = temp.docker(*args, **kwargs)
        if args[:2] == ('volume', 'create'):
            os.mkfifo(real_project / 'added-after-volume')
        return result

    monkeypatch.setattr(jail.launcher, 'docker', docker)
    with pytest.raises(ValueError, match='Workspace contains a socket, FIFO or device'):
        temp.run('--network', 'none', '--volume', home)
    assert not temp.running
    created = [cmd[-1] for cmd in temp.commands if cmd[:2] == ('volume', 'create')]
    assert len(created) == 1
    assert [cmd for cmd in temp.commands if cmd[:2] == ('volume', 'rm')] == [('volume', 'rm', created[0])]
    assert temp.volumes == {home}


def test_temporary_launch_uses_the_directory_identity_checked_during_planning(
    jail, monkeypatch, real_project, tmp_path,
):
    source = tmp_path / 'source'
    source.mkdir()
    plan = jail.launcher.plan

    def plan_then_replace(*args, **kwargs):
        result = plan(*args, **kwargs)
        source.rename(tmp_path / 'old-source')
        source.mkdir()
        return result

    monkeypatch.setattr(jail.launcher, 'plan', plan_then_replace)
    temp = Temp(jail, monkeypatch, real_project)
    with pytest.raises(ValueError, match='was replaced after Jail checked it'):
        temp.run('--input', str(source))
    assert not temp.running
    assert not any(cmd[:2] in (('volume', 'create'), ('network', 'create')) for cmd in temp.commands)


def test_temporary_launch_refuses_when_planning_selects_a_different_project(
    jail, monkeypatch, real_project, tmp_path,
):
    other = tmp_path / 'other'
    other.mkdir()
    workspace = jail.launcher.workspace
    monkeypatch.setattr(jail.launcher, 'workspace', lambda path: workspace(other))
    temp = Temp(jail, monkeypatch, real_project)
    with pytest.raises(ValueError, match='changed after Jail checked it'):
        temp.run()
    assert not temp.running and not temp.commands


def test_temporary_launch_explains_a_missing_project(jail, monkeypatch, tmp_path):
    temp = Temp(jail, monkeypatch, tmp_path / 'missing')
    with pytest.raises(ValueError, match='Select an existing directory'):
        temp.run()
    assert not temp.running and not temp.commands


def test_temporary_launch_reports_volume_lookup_failures(jail, monkeypatch, real_project):
    temp = Temp(jail, monkeypatch, real_project)

    def docker(*args, **kwargs):
        if args[:2] == ('volume', 'exists'):
            return subprocess.CompletedProcess(args, 125, stderr='volume lookup failed')
        return temp.docker(*args, **kwargs)

    monkeypatch.setattr(jail.launcher, 'docker', docker)
    with pytest.raises(subprocess.CalledProcessError) as failed:
        temp.run('--volume', 'jail-0123456789abcdef0123-home')
    assert failed.value.stderr == 'volume lookup failed'
    assert not temp.running
    assert not any(cmd[:2] in (('volume', 'create'), ('network', 'create')) for cmd in temp.commands)


def test_a_deny_survives_another_projects_teardown_mid_refresh(jail, monkeypatch, real_project, tmp_path):
    """Another project's one-off run removes its folder under its own lock, so it can vanish between the check
    and the read; the refresh still updates every relay of this project."""
    sessions = jail.paths.data_dir() / 'sessions'
    mine, theirs = sessions / 'mine', sessions / 'theirs'
    for folder, owner in ((mine, real_project), (theirs, tmp_path / 'other')):
        folder.mkdir(parents=True)
        jail.policy.publish(folder, owner)
    real_is_file = Path.is_file

    def is_file(self):
        found = real_is_file(self)
        if self == theirs / 'project':
            shutil.rmtree(theirs)  # their teardown, right after the check
        return found
    monkeypatch.setattr(Path, 'is_file', is_file)
    deny(jail, real_project)
    assert 'pypi.org' not in policy_hosts(mine)


def test_a_refresh_skips_only_a_folder_that_is_gone(jail, monkeypatch, real_project):
    sessions = jail.paths.data_dir() / 'sessions'
    kept, broken = sessions / 'kept', sessions / 'broken'
    for folder in (kept, broken):
        folder.mkdir(parents=True)
        jail.policy.publish(folder, real_project)
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [sessions / 'gone', kept])
    deny(jail, real_project)
    assert 'pypi.org' not in policy_hosts(kept)
    (broken / 'policy.json').write_text('not json')
    monkeypatch.setattr(jail.network, 'live_policy_dirs', lambda p: [broken, kept])
    with pytest.raises(ValueError, match='not valid JSON'):  # present but unreadable is never skipped
        jail.network.refresh_policy(real_project)


def test_a_temporary_launch_and_a_shared_launch_of_one_project_never_deadlock(jail, monkeypatch, real_project):
    """The shared start holds the project lock and is about to take the launch gate when the temporary launch
    begins. The temporary launch must queue on the project lock, not take the gate first."""
    env = jail.jail_env
    order, holding, contended = [], threading.Event(), threading.Event()
    real_gate = env.launch_gate

    def on_block(path):
        if threading.current_thread() is threading.main_thread():
            contended.set()

    jail._contention_hooks.append(on_block)

    def gate(*a, **k):
        holding.set()
        assert contended.wait(LIMIT), 'the temporary launch never contended on project_lock'
        return real_gate(*a, **k)
    monkeypatch.setattr(env, 'launch_gate', gate)
    monkeypatch.setattr(env, 'docker', lambda *a, **k: done())
    monkeypatch.setattr(env, 'inspect', lambda name: None)
    monkeypatch.setattr(env, 'ensure_engine', lambda: None)
    monkeypatch.setattr(env, 'engine', lambda: None)
    monkeypatch.setattr(env, 'controller_image', lambda: 'img')
    monkeypatch.setattr(env, 'start_locked', lambda *a, **k: order.append('shared'))
    env.DEFAULT_STATE.mkdir(parents=True, exist_ok=True)
    shared = Actor(env.ensure, real_project, env.DEFAULT_STATE)
    try:
        shared.start()
        assert holding.wait(LIMIT)
        temp = Temp(jail, monkeypatch, real_project, lambda temp: order.append('temp') or True)
        try:
            assert temp.run() == 0
        finally:
            contended.set()
        shared.result()
    finally:
        jail._contention_hooks.remove(on_block)
    assert order == ['shared', 'temp']


# ---- the relay's first upstream write ---------------------------------------------------------------

def test_a_deny_during_the_handshake_stops_the_first_upstream_write(jail, monkeypatch, tmp_path):
    relay = jail.relay
    policy = tmp_path / 'policy.json'

    def publish(hosts):
        temp = tmp_path / 'next.json'
        temp.write_text(json.dumps({'schema': 4, 'mode': 'relay', 'denies': [],
                                    'destinations': [{'host': h, 'port': 443} for h in hosts]}))
        os.replace(temp, policy)  # a new inode, as the host's atomic replace makes
    publish(['gateway.test'])
    monkeypatch.setattr(relay, 'POLICY_PATH', policy)
    monkeypatch.setattr(relay, 'address_denial', lambda address, private: None)
    upstream = socket.create_server(('127.0.0.1', 0))
    upstream.settimeout(LIMIT)
    monkeypatch.setattr(relay, 'resolve', lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, '',
                                                                upstream.getsockname())])
    real_hello = relay.client_hello

    def client_hello(sock, host, deadline=None):
        first = real_hello(sock, host, deadline=deadline)
        publish([])  # jail net deny lands while the hello was being read
        return first
    monkeypatch.setattr(relay, 'client_hello', client_hello)
    from test_runtime import hello
    with relay.Server(('127.0.0.1', 0), relay.Relay, clients={'127.0.0.1'}) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with socket.create_connection(server.server_address, timeout=LIMIT) as client:
                client.sendall(b'CONNECT gateway.test:443 HTTP/1.1\r\n\r\n')
                assert client.recv(64).startswith(b'HTTP/1.1 200')
                client.sendall(hello('gateway.test'))
                far, _ = upstream.accept()
                far.settimeout(LIMIT)
                assert far.recv(65536) == b''  # closed without a byte
        finally:
            server.shutdown()
            upstream.close()


# ---- the shared container: desktop entry, Remote Control --------------------------------------------


@pytest.mark.parametrize('launches', [True, False])
def test_claude_remote_start_waits_for_the_process_to_appear(jail, tmp_path, launches):
    command = jail.jail_env.REMOTE_COMMANDS['claude'].replace('/tmp/claude-remote-control.log', '$REMOTE_LOG')
    marker = tmp_path / 'ready'
    scripts = {
        'pgrep': 'test -f "$REMOTE_READY"',
        'setsid': 'exec "$@"',
        'claude': ('sleep 0.15; touch "$REMOTE_READY"; '
                   'for n in $(seq 30); do test ! -e "$REMOTE_STOP" || exit; sleep 0.1; done')
        if launches else 'exit 1',
        'seq': 'for n in 1 2 3 4 5 6 7 8 9 10; do echo "$n"; done',
    }
    for name, script in scripts.items():
        path = tmp_path / name
        path.write_text('#!/bin/sh\n' + script + '\n')
        path.chmod(0o755)
    stop = tmp_path / 'stop'
    env = dict(os.environ, PATH=f'{tmp_path}:{os.defpath}', REMOTE_READY=str(marker), REMOTE_STOP=str(stop),
               REMOTE_LOG=str(tmp_path / 'claude-remote-control.log'))
    try:
        result = subprocess.run(['/bin/sh', '-c', command], capture_output=True, text=True, env=env, timeout=LIMIT)
        assert (result.returncode == 0) == launches
        assert marker.exists() == launches
    finally:
        stop.touch()


class World:
    """The shared container's start, stop and Remote Control processes against a fake engine, through the real
    ensure, start_locked, stop, set_apps and remote_control."""

    def __init__(self, jail, monkeypatch, project):
        self.jail, self.env = jail, jail.jail_env
        env = self.env
        self.project, self.state = project, env.DEFAULT_STATE.resolve()
        self.state.mkdir(parents=True, exist_ok=True)
        self.tag, self.name, self.relay, self.bridge, self.network = env.names(project)
        self.containers, self.processes, self.lock = set(), set(), threading.Lock()
        self.home, self.labels = None, {}
        for name in ('engine', 'ensure_engine', 'prepare_accounts'):
            monkeypatch.setattr(env, name, lambda *a, **k: None)
        monkeypatch.setattr(env, 'controller_image', lambda: 'img')
        monkeypatch.setattr(env, 'limit_args', lambda: ['--memory=1g'])
        monkeypatch.setattr(env, 'start_github_broker', lambda *a, **k: None)
        monkeypatch.setattr(env, 'running_containers', lambda *a, name=None, **k: [self.inspect(name)]
                            if name == self.name and self.name in self.containers else [])
        monkeypatch.setattr(env, 'active_sessions', lambda name: 0)
        monkeypatch.setattr(env, 'launch_gate', lambda sources, docker, replacing=None: env.launch_lock())
        monkeypatch.setattr(env, 'server_identity', self.server_identity)
        monkeypatch.setattr(env, 'docker', self.docker)
        monkeypatch.setattr(env, 'inspect', self.inspect)
        monkeypatch.setattr(env, 'start_remote', self.start_remote)
        monkeypatch.setattr(env, 'stop_remote', lambda container, tools: self.processes.difference_update(tools) or [])
        real_run = subprocess.run
        monkeypatch.setattr(env.subprocess, 'run', lambda argv, *a, **k: done() if argv[0] == '/usr/bin/ssh'
                            else real_run(argv, *a, **k))
        base = self.state / self.tag
        base.mkdir(parents=True, exist_ok=True)
        (base / 'client_key').write_text('key')
        (base / 'client_key.pub').write_text('ssh-ed25519 AAAA client\n')

    def start_remote(self, project, tools):
        self.processes.update(tools)
        return set()

    def server_identity(self, base):
        sshd = base / 'sshd'
        sshd.mkdir(mode=0o700, exist_ok=True)
        (sshd / 'ssh_host_ed25519_key.pub').write_text('ssh-ed25519 AAAAhost jail\n')
        return sshd

    def docker(self, *args, check=True, **kw):
        args = tuple(map(str, args))
        with self.lock:
            if args[:1] == ('run',) and '--name' in args:
                name = args[args.index('--name') + 1]
                self.containers.add(name)
                if name == self.name:
                    self.labels = dict(v.split('=', 1) for k, v in zip(args, args[1:]) if k == '--label' and '=' in v)
                    self.home = next(x.split(',')[1].removeprefix('src=') for x in args if x.endswith(',dst=/home/agent'))
            elif args[:2] == ('rm', '-f'):
                self.containers.discard(args[2])
                if args[2] == self.name:
                    self.processes.clear()
        if args[:2] == ('network', 'inspect'):
            return done(json.dumps([{'subnets': [{'subnet': '10.89.0.0/24'}]}]))
        return done()

    def inspect(self, name):
        if name not in self.containers:
            return None
        networks = {self.network: {'IPAddress': '10.89.0.2'}}
        ports = {'2222/tcp': [{'HostIp': '127.0.0.1', 'HostPort': '40222'}]}
        mounts = [{'Destination': '/home/agent', 'Source': self.home}] if name == self.name else []
        return {'Id': name, 'State': {'Running': True}, 'Image': '', 'Mounts': mounts,
                'Config': {'Labels': self.labels},
                'NetworkSettings': {'Networks': networks, 'Ports': ports}}

    def registered(self):
        settings = Path.home() / '.claude/settings.json'
        entries = json.loads(settings.read_text()).get('sshConfigs', []) if settings.is_file() else []
        return any(e.get('id') == self.name for e in entries)

    def apps_state(self):
        """(desktop entry, ssh_config, container pieces)"""
        return self.registered(), (self.state / self.tag / 'ssh_config').is_file(), frozenset(self.containers)

    def full(self):
        return frozenset({self.name, self.relay, self.bridge})

    def switch(self):
        return self.env.remote_tools(self.state, self.project)

    def off(self):
        self.env.main(['off', '--project', str(self.project)])


@pytest.fixture
def world(jail, monkeypatch, real_project):
    return World(jail, monkeypatch, real_project)


def test_apps_on_and_apps_off_end_as_one_after_the_other(world, monkeypatch):
    """apps off arrives between apps on's start and its desktop entry. It used to slip in there, leaving the
    entry registered for a container it had just stopped."""
    env, actor = world.env, None
    real_set = env.set_apps

    def set_apps(project, state, on):
        nonlocal actor
        if on and actor is None:
            actor = Actor(world.off)
            wait_until_blocked_or_done(world.jail, actor)
        return real_set(project, state, on)
    monkeypatch.setattr(env, 'set_apps', set_apps)
    env.run('codex', world.project, world.state, apps=True)
    actor.result()
    assert world.apps_state() in ((False, False, frozenset()), (True, True, world.full()))


def test_a_start_during_apps_offs_stop_waits_for_the_whole_stop(world, monkeypatch):
    """A desktop connection starting the container while apps off removes it: the stop used to run outside the
    project lock, so it removed half of the new container."""
    env = world.env
    env.run('codex', world.project, world.state, apps=True)
    assert world.containers == world.full()
    starting, real_docker = None, world.docker

    def docker(*args, **kw):
        nonlocal starting
        if tuple(args[:3]) == ('rm', '-f', world.bridge) and starting is None:
            real_docker(*args, **kw)
            starting = Actor(env.ensure, world.project, world.state)
            wait_until_blocked_or_done(world.jail, starting)
            return done()
        return real_docker(*args, **kw)
    monkeypatch.setattr(env, 'docker', docker)
    world.off()
    starting.result()
    assert world.apps_state() == (False, False, world.full())  # off, then a complete new start


def test_remote_control_on_and_off_end_as_one_after_the_other(world, monkeypatch):
    env, actor = world.env, None
    env.ensure(world.project, world.state)
    real_start = env.start_remote

    def start_remote(project, tools):
        nonlocal actor
        if actor is None:
            actor = Actor(env.remote_control, world.project, world.state, 'off', ('claude',))
            wait_until_blocked_or_done(world.jail, actor)  # before the fix the off finished here, with nothing to stop yet
        return real_start(project, tools)
    monkeypatch.setattr(env, 'start_remote', start_remote)
    env.remote_control(world.project, world.state, 'on', ('claude',))
    actor.result()
    assert (world.switch(), world.processes) == ((), set())


@pytest.mark.parametrize('damage', ['json', 'nested', 'large', 'settings-link', 'folder-link', 'config', 'switch'])
def test_remote_off_stops_the_process_despite_damaged_settings(world, capsys, damage):
    env, state, project = world.env, world.state, world.project
    assert env.remote_control(project, state, 'on', ('claude',)) == 0
    assert world.processes == {'claude'}
    settings = Path(world.home) / '.claude/settings.json'
    outside = project / 'outside.json'
    outside.write_text('{"untouched": true}')
    expected = 'Could not restore Claude privacy settings'
    if damage == 'json':
        settings.write_text('[')
    elif damage == 'nested':
        depth = 100_000
        settings.write_text('[' * depth + ']' * depth)
        expected = 'maximum recursion depth exceeded'
    elif damage == 'large':
        settings.write_text('x' * ((1 << 20) + 1))
    elif damage == 'settings-link':
        settings.unlink()
        settings.symlink_to(outside)
    elif damage == 'folder-link':
        settings.parent.rename(settings.parent.with_name('old-claude'))
        settings.parent.symlink_to(project, target_is_directory=True)
    elif damage == 'config':
        config = env.config.path()
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text('version = 1\n[profiles.default]\nprivacy = "broken"')
    else:
        switch = env.remote_path(state, project)
        switch.write_text('[]')
        expected = 'Could not read Remote Control switch'

    tools = env.REMOTE_TOOLS if damage == 'switch' else ('claude',)
    assert env.remote_control(project, state, 'off', tools) == 1
    assert world.processes == set() and world.switch() == ()
    assert 'Remote Control is off' not in (err := capsys.readouterr().err)
    assert expected in err
    assert outside.read_text() == '{"untouched": true}'
    if damage == 'settings-link':
        assert settings.is_symlink()
    if damage == 'folder-link':
        assert settings.parent.is_symlink() and not (project / settings.name).exists()


def test_combined_stop_removes_the_container_after_remote_and_desktop_errors(world, capsys):
    env, state, project = world.env, world.state, world.project
    assert env.run('codex', project, state, apps=True) == 0
    assert env.remote_control(project, state, 'on', ('claude',)) == 0
    desktop = Path.home() / '.claude/settings.json'
    desktop.write_text('broken desktop settings')
    depth = 100_000
    (Path(world.home) / '.claude/settings.json').write_text('[' * depth + ']' * depth)

    assert env.main(['off', '--remote', '--project', str(project)]) == 1
    assert world.containers == set() and world.processes == set() and world.switch() == ()
    assert not env.apps_enabled(project, state)
    assert desktop.read_text() == 'broken desktop settings'
    err = capsys.readouterr().err
    assert 'Could not remove the Claude Desktop entry' in err
    assert 'Could not restore Claude privacy settings' in err
    assert 'maximum recursion depth exceeded' in err


def test_partial_remote_off_keeps_an_unreadable_switch_and_stops_the_selected_tool(world, capsys):
    env, state, project = world.env, world.state, world.project
    assert env.remote_control(project, state, 'on') == 0
    switch = env.remote_path(state, project)
    switch.write_text('[]')
    assert env.remote_control(project, state, 'off', ('claude',)) == 1
    assert world.processes == {'codex'}
    assert switch.read_text() == '[]'
    assert 'Could not read Remote Control switch' in capsys.readouterr().err


@pytest.mark.parametrize('retry', [False, True])
def test_teardown_restores_the_pending_home_when_start_never_ran(world, mounted_home, monkeypatch, retry):
    env, state, project = world.env, world.state, world.project
    tag = env.names(project)[0]
    mounted_home(env, project, state, 'previous')
    pending = env.expected_home(state, tag, 'next', None)
    home = Path(pending['home'])
    home.mkdir(parents=True, exist_ok=True)
    env.write_profile(home, '.claude/settings.json', '{"env":{"JAIL_STRICT_PRIVACY":"1"}}')
    env.set_remote(state, project, ('claude',))
    env.configure_claude(home, remote=True)
    base = state / tag
    session = base / 'policy/session.json'
    before = session.read_text()
    wanted = '{"profile":"next"}'
    (base / env.PENDING_HOME).write_text(json.dumps({
        **pending, 'previous_session': before, 'previous_container': 'agent-id',
        'session': env.session_digest(wanted),
    }))
    session.write_text(wanted)
    for confirm in (False, True):
        with pytest.raises(ValueError, match='confirm-all-engines-stopped'):
            env.stop(project, state, confirm_original_engine=confirm)
        assert (base / env.PENDING_HOME).exists() and session.read_text() == wanted
    docker = env.docker
    def list_connections(*args, **kw):
        if args == ('system', 'connection', 'list', '--format', 'json'):
            return done('[]')
        return docker(*args, **kw)
    monkeypatch.setattr(env, 'docker', list_connections)
    monkeypatch.setattr(env, 'engine_on', lambda *args, **kw: env.backend())
    if retry:
        configure = env.configure_claude

        def fail_pending(folder, *args):
            if folder == home:
                raise OSError('pending home is read-only')
            configure(folder, *args)

        with monkeypatch.context() as temporary:
            temporary.setattr(env, 'configure_claude', fail_pending)
            with pytest.raises(ValueError, match='pending home is read-only'):
                env.confirm_stopped_connections(project, state)
        assert (base / env.PENDING_HOME).exists()
    else:
        assert env.remote_control(project, state, 'off', ('claude',)) == 0
        assert json.loads((home / '.claude/settings.json').read_text())['env'][env.BLANKET] == '1'
    assert env.main(['stop', '--project', str(project), '--confirm-all-engines-stopped']) == 0
    assert not (base / env.PENDING_HOME).exists() and session.read_text() == before
    assert json.loads((home / '.claude/settings.json').read_text())['env'][env.BLANKET] == '1'


def test_stop_preserves_removal_and_confirmation_errors(world, monkeypatch):
    env, state, project = world.env, world.state, world.project
    env.ensure(project, state)
    original_running = env.running_containers
    original_docker = env.docker

    def docker(*argv, **options):
        if argv == ('rm', '-f', world.name):
            raise subprocess.CalledProcessError(125, argv, stderr='agent removal refused')
        if argv == ('network', 'rm', world.network):
            raise subprocess.TimeoutExpired(argv, 1, stderr=b'network response')
        return original_docker(*argv, **options)

    calls = []

    def running(*args, name=None, **kwargs):
        calls.append(name)
        if name == env.names(project)[2]:
            return [{'Id': 'still-running-relay'}]
        return original_running(*args, name=name, **kwargs)

    monkeypatch.setattr(env, 'docker', docker)
    monkeypatch.setattr(env, 'running_containers', running)
    with pytest.raises(ValueError) as exc:
        env.stop(project, state)
    message = str(exc.value)
    assert 'agent removal refused' in message and 'timed out' in message
    assert f'Could not confirm {env.names(project)[2]} stopped' in message
    assert world.name + '-github' in calls


@pytest.mark.parametrize('network', ['absent', 'occupied', 'offline'])
def test_stop_checks_why_network_removal_failed(world, monkeypatch, network):
    env = world.env
    checked = []

    def docker(*argv, **options):
        if argv[:2] == ('network', 'rm'):
            return subprocess.CompletedProcess(argv, 125, stdout='', stderr='network removal refused')
        assert argv[:2] == ('network', 'exists')
        checked.append(argv[2])
        code = {'absent': 1, 'occupied': 0, 'offline': 125}[network]
        return subprocess.CompletedProcess(argv, code, stdout='', stderr='')

    monkeypatch.setattr(env, 'docker', docker)
    monkeypatch.setattr(env, 'local_engine_offline', lambda run: network == 'offline')
    if network == 'occupied':
        with pytest.raises(ValueError, match='network removal refused'):
            env.stop(world.project, world.state)
    else:
        env.stop(world.project, world.state)
    assert len(checked) == (1 if network == 'offline' else 2)


def test_remote_off_distinguishes_an_unreachable_engine_from_an_absent_container(world, monkeypatch, capsys):
    env, state, project = world.env, world.state, world.project
    assert env.remote_control(project, state, 'off') == 0
    capsys.readouterr()
    env.set_remote(state, project, ('claude',))

    def unreachable(*args, **kwargs):
        raise ValueError('Podman is unreachable')

    monkeypatch.setattr(env, 'running_containers', unreachable)
    assert env.remote_control(project, state, 'off') == 1
    assert world.switch() == ()
    err = capsys.readouterr().err
    assert 'Podman is unreachable' in err and 'Remote Control is off' not in err


def test_remote_off_restores_only_the_broker_home_it_mounted(jail, mounted_home, tmp_path, monkeypatch):
    env = jail.jail_env
    state = tmp_path / 'state'
    config = env.config.path()
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text('version = 1\n[profiles.default]\nprivacy = "strict"')
    first, second = tmp_path / 'first', tmp_path / 'second'
    binding = {'app_id': 1, 'installation_id': 2, 'repository_ids': [1], 'permissions': {'metadata': 'read'}}
    live = mounted_home(env, first, state, binding=binding)
    other = mounted_home(env, second, state, binding=binding)
    first_home, second_home = (Path(info['Mounts'][0]['Source']) for info in (live, other))
    for project, home in ((first, first_home), (second, second_home)):
        env.configure_claude(home, remote=False, strict=True)
        env.configure_claude(home, remote=True, strict=True)
        env.set_remote(state, project, ('claude',))
    other_settings = second_home / '.claude/settings.json'
    before = other_settings.read_text()
    monkeypatch.setattr(env, 'broker_engine', lambda run: ('test-engine', None))
    monkeypatch.setattr(env, 'running_containers', lambda *a, **k: [live])
    monkeypatch.setattr(env, 'stop_remote', lambda *a: [])

    assert env.remote_control(first, state, 'off', ('claude',)) == 0
    restored = json.loads((first_home / '.claude/settings.json').read_text())
    assert restored['env'][env.BLANKET] == '1'
    assert other_settings.read_text() == before
    assert env.remote_tools(state, second) == ('claude',)


def test_combined_remote_stop_uses_the_confirmed_original_engine(world, mounted_home, monkeypatch):
    env, state, project = world.env, world.state, world.project
    binding = {'app_id': 1, 'installation_id': 2, 'repository_ids': [1], 'permissions': {'metadata': 'read'}}
    mounted_home(env, project, state, binding=binding)
    staged = state / world.tag / 'github'
    staged.mkdir()
    key = staged / 'app.pem'
    key.write_text('synthetic')
    monkeypatch.setattr(env, 'broker_engine', lambda run: ('changed-address', None))

    assert env.main(['stop', '--remote', '--confirm-original-engine', '--project', str(project)]) == 0
    assert not key.exists()
    assert env.read_home_record(state, world.tag)['container'] is None


def test_remote_stop_checks_both_tools_when_one_fails(jail, monkeypatch):
    env = jail.jail_env
    calls = []

    def docker(*args, **kwargs):
        tool = next(tool for tool, words in env.REMOTE_STOP.items() if tuple(words) == args[2:])
        calls.append((tool, kwargs['timeout']))
        if tool == 'claude':
            return subprocess.CompletedProcess(args, 1, stdout='', stderr='process still running')
        return subprocess.CompletedProcess(args, 0, stdout='{"status":"notRunning"}', stderr='')

    monkeypatch.setattr(env, 'docker', docker)
    [error] = env.stop_remote('agent-id', ('claude', 'codex'))
    assert error.endswith('process still running')
    assert [tool for tool, _ in calls] == ['claude', 'codex']
    assert all(timeout > 0 for _, timeout in calls)


def test_jail_claude_remote_reports_startup_failure(world, monkeypatch, capsys):
    env = world.env
    monkeypatch.setattr(env, 'start_remote', lambda project, tools: set(tools))
    assert env.run('claude', world.project, world.state, remote=True) == 1
    assert 'Remote Control is running' not in capsys.readouterr().err


def test_an_off_during_a_start_that_read_the_switch_stops_what_the_start_starts(world, monkeypatch):
    """A desktop connection's start reads the switch (on), then Remote Control is turned off before the start
    starts the process. The off used to return first, and the start then ran Remote Control with the switch off."""
    env, actor = world.env, None
    env.set_remote(world.state, world.project, ('claude',))
    env.DEFAULT_STATE.mkdir(parents=True, exist_ok=True)
    real_link = env.link_ssh

    def link_ssh(*a, **k):
        nonlocal actor
        real_link(*a, **k)
        if actor is None:
            actor = Actor(env.remote_control, world.project, world.state, 'off', ('claude',))
            wait_until_blocked_or_done(world.jail, actor)
    monkeypatch.setattr(env, 'link_ssh', link_ssh)
    env.ensure(world.project, world.state)
    actor.result()
    assert world.containers == world.full()
    assert (world.switch(), world.processes) == ((), set())


# ---- the Podman machine and its user IDs ------------------------------------------------------------

def session_probe(tmp_path):
    """A fake podman that records the session and process group `machine start` ran in."""
    out = tmp_path / 'started'
    script = tmp_path / 'podman'
    script.write_text(
        f'#!{sys.executable}\nimport os, sys\n'
        "if sys.argv[1:3] == ['machine', 'list']: print('[{\"Name\": \"m\"}]')\n"
        f"elif sys.argv[1:3] == ['machine', 'start']: open({str(out)!r}, 'w').write(f'{{os.getsid(0)}} {{os.getpgid(0)}} {{os.getpid()}}')\n"
    )
    script.chmod(0o755)
    return script, out


def started_alone(out):
    sid, pgid, pid = map(int, out.read_text().split())
    return sid == pgid == pid and sid != os.getsid(0)  # leads a session of its own


def test_connecting_starts_the_podman_machine_in_its_own_session(jail, monkeypatch, tmp_path):
    env = jail.jail_env
    script, out = session_probe(tmp_path)
    monkeypatch.setattr(env.hosttools, 'find', lambda name: str(script))
    monkeypatch.setattr(env.platform, 'system', lambda: 'Darwin')
    monkeypatch.setattr(env.podman, 'local_machine_state', lambda run: ('stopped', 'podman-machine-default'))
    monkeypatch.setattr(env, 'harden_podman_machine_subids', lambda machine=None: True)
    calls = []

    def engine():
        calls.append(1)
        if len(calls) == 1 or not out.exists():
            raise subprocess.CalledProcessError(125, 'podman info')

    monkeypatch.setattr(env, 'engine', engine)
    env.ensure_engine()
    assert started_alone(out)


def test_setup_starts_the_podman_machine_in_its_own_session(jail, monkeypatch, tmp_path):
    launcher = jail.launcher
    script, out = session_probe(tmp_path)
    monkeypatch.setattr(launcher.hosttools, 'find', lambda name: str(script))
    monkeypatch.setattr(launcher.platform, 'system', lambda: 'Darwin')
    monkeypatch.setattr(launcher, 'engine_basic', lambda: (_ for _ in ()).throw(subprocess.CalledProcessError(125, 'podman info')))
    launcher.podman_machine()
    assert started_alone(out)


def test_temporary_launch_starts_the_selected_mac_vm(jail, project, monkeypatch, tmp_path, capfd):
    popen = subprocess.Popen
    temp = Temp(jail, monkeypatch, project)
    script, out = session_probe(tmp_path)
    launcher = jail.launcher
    monkeypatch.setattr(launcher.hosttools, 'find', lambda name: str(script))
    monkeypatch.setattr(launcher.platform, 'system', lambda: 'Darwin')

    def engine():
        if not out.exists():
            raise subprocess.CalledProcessError(125, 'podman info')

    def docker(*args, **kwargs):
        if args[:2] == ('machine', 'list'):
            return done(json.dumps([{'Name': 'work-machine', 'Running': False}]))
        if args[:3] == ('system', 'connection', 'list'):
            return done(json.dumps([{'Name': 'work-machine', 'Default': True, 'IsMachine': True}]))
        return temp.docker(*args, **kwargs)

    def launch(command, **kwargs):
        if command[1] == 'machine':
            assert command[2:] == ['start', '--', 'work-machine']
            assert kwargs['stdout'] is sys.stderr and kwargs['stdin'] == subprocess.DEVNULL
            return popen(command, **kwargs)
        return temp.popen(command, **kwargs)

    monkeypatch.setattr(launcher, 'engine', engine)
    monkeypatch.setattr(launcher, 'docker', docker)
    monkeypatch.setattr(launcher, 'harden_podman_machine_subids', lambda machine=None: True)
    monkeypatch.setattr(launcher.subprocess, 'Popen', launch)
    assert temp.run() == 0
    assert started_alone(out)
    assert capfd.readouterr().out == ''


@pytest.mark.parametrize('connection', ['JAIL_PODMAN_CONNECTION', 'CONTAINER_CONNECTION', 'CONTAINER_HOST'])
def test_mac_machine_start_leaves_an_explicit_engine_alone(jail, monkeypatch, connection):
    monkeypatch.setattr(jail.podman.platform, 'system', lambda: 'Darwin')
    monkeypatch.setenv(connection, 'other')
    assert jail.podman.stopped_local_machine(lambda *args: pytest.fail(f'probed a local machine: {args}')) is None


@pytest.mark.parametrize('available', ['none', 'remote', 'rootful'])
def test_temporary_launch_does_not_create_or_start_an_unselected_vm(jail, project, monkeypatch, available):
    temp = Temp(jail, monkeypatch, project)

    def engine():
        if available == 'rootful':
            raise ValueError('Jail requires rootless Podman')
        raise subprocess.CalledProcessError(125, 'podman info')

    def docker(*args, **kwargs):
        assert available != 'rootful', 'a responding engine should never trigger VM startup'
        if args[:2] == ('machine', 'list'):
            machines = [{'Name': 'local', 'Running': False}] if available == 'remote' else []
            return done(json.dumps(machines))
        if args[:3] == ('system', 'connection', 'list'):
            connections = [{'Name': 'remote', 'Default': True, 'IsMachine': False}] if available == 'remote' else []
            return done(json.dumps(connections))
        pytest.fail(f'unexpected Podman command: {args}')

    monkeypatch.setattr(jail.launcher.platform, 'system', lambda: 'Darwin')
    monkeypatch.setattr(jail.launcher, 'engine', engine)
    monkeypatch.setattr(jail.launcher, 'docker', docker)
    error = ValueError if available == 'rootful' else subprocess.CalledProcessError
    with pytest.raises(error):
        temp.run()


@pytest.mark.parametrize('stderr', ['engine connection refused', b'engine connection refused'])
def test_launcher_reports_subprocess_stderr(jail, monkeypatch, capsys, stderr):
    def docker(*args, **kwargs):
        raise subprocess.CalledProcessError(125, ['podman', *args], stderr=stderr)

    monkeypatch.setattr(jail.podman, 'docker', docker)
    monkeypatch.setattr(sys, 'argv', ['jail', 'build'])
    with pytest.raises(SystemExit) as exc:
        runpy.run_path(str(ROOT / 'containers/launcher.py'), run_name='__main__')
    assert exc.value.code == 1
    assert capsys.readouterr().err.endswith('\nengine connection refused\n')


def mapping(*sizes):
    rows = [{'container_id': 0, 'host_id': 501, 'size': sizes[0]}]
    rows += [{'container_id': 1, 'host_id': 100000, 'size': s} for s in sizes[1:]]
    return rows


def test_doctor_passes_a_full_user_id_range(jail):
    ok, detail = jail.jail_env.podman.check_id_mappings({'uidmap': mapping(1, 1000000), 'gidmap': mapping(1, 1000000)})
    assert ok and '1000001 user' in detail


@pytest.mark.parametrize('system, location', [('Darwin', 'inside the Podman machine (enter it with podman machine ssh)'),
                                               ('Linux', 'on the Podman host')])
def test_doctor_fails_a_single_mapped_id_and_says_how_to_fix_it(jail, monkeypatch, system, location):
    """The state an emptied /etc/subuid leaves: only your own ID, so every image fails with permission denied."""
    monkeypatch.setattr(jail.doctor.platform, 'system', lambda: system)
    ok, detail = jail.jail_env.podman.check_id_mappings({'uidmap': mapping(1), 'gidmap': mapping(1, 1000000)})
    assert not ok and 'permission denied' in detail and location in detail
    assert 'unused ranges' in detail and 'keep existing mappings' in detail
    assert 'podman system migrate as that user on the same system' in detail


@pytest.mark.parametrize('reported', [None, {}, {'uidmap': [{'size': '1'}], 'gidmap': []}])
def test_doctor_fails_mappings_it_cannot_read(jail, reported):
    assert not jail.jail_env.podman.check_id_mappings(reported)[0]


def test_doctor_runs_the_user_id_check_on_podmans_own_report(jail, monkeypatch, fake_engine):
    info = {'host': {'idMappings': {'uidmap': mapping(1), 'gidmap': mapping(1)}}}
    fake_engine.reply(json.dumps(info))  # the other checks get it too, and fail on their own terms
    monkeypatch.setattr(jail.launcher, 'docker', lambda *a, **k: done(json.dumps(info)))
    rows = {name: (status, detail) for name, status, detail in jail.doctor.runtime()}
    assert rows['user IDs'][0] == 'fail'


def test_engine_fails_fast_when_subordinate_ids_are_missing(jail, monkeypatch):
    bad = {'host': {'os': 'linux', 'security': {'rootless': True}, 'idMappings': {'uidmap': mapping(1), 'gidmap': mapping(1)}}}
    monkeypatch.setattr(jail.launcher, 'docker', lambda *a, **k: done(json.dumps(bad)))
    with pytest.raises(ValueError, match='permission denied'):
        jail.launcher.engine()


def test_ensure_engine_does_not_restart_vm_on_missing_subids(jail, monkeypatch):
    env = jail.jail_env
    monkeypatch.setattr(env.platform, 'system', lambda: 'Darwin')
    monkeypatch.setattr(env, 'engine', lambda: (_ for _ in ()).throw(ValueError('fewer than the 65536')))
    monkeypatch.setattr(env, 'podman_start', lambda *a, **k: pytest.fail('should not restart a running VM'))
    with pytest.raises(ValueError, match='65536'):
        env.ensure_engine()


def test_ensure_engine_serializes_concurrent_vm_starts_with_machine_lock(jail, monkeypatch):
    env = jail.jail_env
    monkeypatch.setattr(env.platform, 'system', lambda: 'Darwin')
    started = threading.Event()
    release = threading.Event()
    starts = []
    hardened = []
    running = {'up': False}

    def engine():
        if not running['up']:
            raise subprocess.CalledProcessError(125, 'podman info')

    def start(machine='podman-machine-default'):
        starts.append(machine)
        started.set()
        assert release.wait(5)
        running['up'] = True

    monkeypatch.setattr(env, 'engine', engine)
    monkeypatch.setattr(env.podman, 'local_machine_state', lambda run: ('running', 'podman-machine-default') if running['up'] else ('stopped', 'podman-machine-default'))
    monkeypatch.setattr(env, 'podman_start', start)
    monkeypatch.setattr(env, 'harden_podman_machine_subids', lambda machine=None: hardened.append(machine) or True)

    errors = []
    contended = threading.Event()

    def worker():
        try:
            env.ensure_engine()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            if threading.current_thread() is second:
                contended.set()

    first = threading.Thread(target=worker)
    second = threading.Thread(target=worker)

    def on_block(path):
        if threading.current_thread() is second:
            contended.set()

    jail._contention_hooks.append(on_block)
    try:
        first.start()
        assert started.wait(5)
        second.start()
        assert contended.wait(LIMIT)
        release.set()
        first.join(5)
        second.join(5)
    finally:
        jail._contention_hooks.remove(on_block)
    assert not errors
    assert starts == ['podman-machine-default']
    assert hardened == ['podman-machine-default']


def test_warm_ensure_engine_skips_vm_hardening(jail, monkeypatch):
    env = jail.jail_env
    monkeypatch.setattr(env.platform, 'system', lambda: 'Darwin')
    monkeypatch.setattr(env, 'engine', lambda: None)
    monkeypatch.setattr(env, 'harden_podman_machine_subids', lambda *a, **k: pytest.fail('warm launch must not SSH'))
    env.ensure_engine()


def test_harden_podman_machine_subids_behavior(jail, monkeypatch, capsys):
    podman = jail.podman
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

    monkeypatch.setattr(podman.hosttools, 'find', lambda name: '/opt/podman/bin/podman')
    monkeypatch.setattr(podman.subprocess, 'run', fake_run)

    monkeypatch.setattr(podman.platform, 'system', lambda: 'Linux')
    assert podman.harden_podman_machine_subids('podman-machine-default') is False
    assert calls == []

    monkeypatch.setattr(podman.platform, 'system', lambda: 'Darwin')
    monkeypatch.setenv('JAIL_PODMAN_CONNECTION', 'remote')
    assert podman.harden_podman_machine_subids('podman-machine-default') is False
    assert calls == []
    monkeypatch.delenv('JAIL_PODMAN_CONNECTION')

    assert podman.harden_podman_machine_subids('work-machine') is True
    assert len(calls) == 1
    cmd, kwargs = calls[0]
    assert cmd[:6] == ['/opt/podman/bin/podman', 'machine', 'ssh', '--username', 'root', '--']
    assert cmd[6] == 'work-machine'
    assert '10-jail-safe-rewrite.conf' in cmd[7] and 'cp --preserve=all' in cmd[7]
    assert kwargs['stdin'] == subprocess.DEVNULL and kwargs['timeout'] == 15 and kwargs['check'] is False

    def fail_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 255, stdout='', stderr='ssh failed\n')

    monkeypatch.setattr(podman.subprocess, 'run', fail_run)
    assert podman.harden_podman_machine_subids('work-machine') is False
    assert 'ssh failed' in capsys.readouterr().err

    def blank_fail(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 255, stdout='', stderr='\n')

    monkeypatch.setattr(podman.subprocess, 'run', blank_fail)
    assert podman.harden_podman_machine_subids('work-machine') is False
    assert 'exit 255' in capsys.readouterr().err


def test_ensure_engine_waits_for_a_starting_vm_instead_of_failing_or_restarting(jail, monkeypatch):
    env = jail.jail_env
    monkeypatch.setattr(env.platform, 'system', lambda: 'Darwin')
    up = {'ready': False}
    hardened = []

    def engine():
        if not up['ready']:
            raise subprocess.CalledProcessError(125, 'podman info')

    def wait(run, probe, **kwargs):
        up['ready'] = True
        return True

    monkeypatch.setattr(env, 'engine', engine)
    # State stays 'starting' even after Podman info responds — wait returning True must still succeed.
    monkeypatch.setattr(env.podman, 'local_machine_state', lambda run: ('starting', 'podman-machine-default'))
    monkeypatch.setattr(env.podman, 'wait_for_starting_machine', wait)
    monkeypatch.setattr(env, 'podman_start', lambda *a, **k: pytest.fail('must not start an already-starting VM'))
    monkeypatch.setattr(env, 'harden_podman_machine_subids', lambda machine=None: hardened.append(machine) or True)
    env.ensure_engine()
    assert hardened == ['podman-machine-default']


def test_wait_for_starting_machine_handles_ready_stopped_and_timeout(jail, monkeypatch):
    podman = jail.podman
    monkeypatch.setattr(podman.platform, 'system', lambda: 'Darwin')
    monkeypatch.setattr(podman.time, 'sleep', lambda _: None)

    # Succeeds when probe passes on second try
    attempts = []

    def probe():
        attempts.append(1)
        if len(attempts) == 1:
            raise subprocess.CalledProcessError(125, 'podman info')

    monkeypatch.setattr(podman, 'local_machine_state', lambda run: ('starting', 'podman-machine-default'))
    assert podman.wait_for_starting_machine(lambda *a: None, probe, timeout=5.0, interval=0.0) is True
    assert len(attempts) == 2

    # Returns False immediately when machine stops starting
    monkeypatch.setattr(podman, 'local_machine_state', lambda run: ('stopped', 'podman-machine-default'))
    assert (
        podman.wait_for_starting_machine(
            lambda *a: None, lambda: (_ for _ in ()).throw(subprocess.CalledProcessError(125, 'podman info')), timeout=5.0, interval=0.0
        )
        is False
    )


@pytest.mark.parametrize('env_var', ['JAIL_PODMAN_CONNECTION', 'CONTAINER_HOST', 'CONTAINER_CONNECTION'])
def test_podman_machine_propagates_validation_errors_and_respects_remote_env(jail, monkeypatch, env_var):
    launcher = jail.launcher
    monkeypatch.setattr(launcher.platform, 'system', lambda: 'Darwin')
    monkeypatch.setenv(env_var, 'remote-engine')
    monkeypatch.setattr(launcher, 'engine_basic', lambda: pytest.fail('remote env should skip local machine creation'))
    launcher.podman_machine()
    monkeypatch.delenv(env_var)
    monkeypatch.setattr(launcher, 'engine_basic', lambda: (_ for _ in ()).throw(ValueError('Jail requires rootless Podman')))
    with pytest.raises(ValueError, match='rootless Podman'):
        launcher.podman_machine()


@pytest.mark.skipif(sys.platform != 'linux', reason='runs Linux GNU coreutils hardening script directly')
def test_subid_harden_and_fixup_scripts_end_to_end(jail, tmp_path):
    podman = jail.podman
    unit = tmp_path / 'fixup-subuid-subgid.service'
    unit.write_text(
        '[Unit]\n'
        '# https://github.com/containers/podman-machine-os/issues/226\n'
        'Description=Add missing newline to subuid and subgid files\n'
        'Before=user@.service\n\n'
        '[Service]\n'
        'Type=oneshot\n'
        'RemainAfterExit=yes\n'
        '# Always append final newline if missing.\n'
        'ExecStart=/usr/bin/sed -i -e "$$a\\\\" /etc/subuid /etc/subgid\n'
    )
    dropin = tmp_path / 'fixup-subuid-subgid.service.d'
    etc = tmp_path / 'etc'
    etc.mkdir()
    subuid = etc / 'subuid'
    subgid = etc / 'subgid'
    subuid.write_text('core:100000:1000000')  # missing trailing newline
    subgid.write_text('core:100000:1000000\n')  # already has newline
    reload_log = tmp_path / 'reloads.log'
    loaded_exec = tmp_path / 'loaded_exec'
    loaded_exec.write_text('/usr/bin/sed -i -e "$a\\" /etc/subuid /etc/subgid\n')
    fail_next = tmp_path / 'fail_next'
    fail_next.write_text('1')
    systemctl = tmp_path / 'systemctl'
    systemctl.write_text(
        '#!/usr/bin/bash\n'
        f'if [[ "$1" == "show" ]]; then cat {str(loaded_exec)!r}; exit 0; fi\n'
        f'if [[ "$1" == "daemon-reload" && -f {str(fail_next)!r} ]]; then rm -f {str(fail_next)!r}; exit 1; fi\n'
        f'echo "$@" >> {str(reload_log)!r}\n'
        f'if [[ -f {str(dropin / "10-jail-safe-rewrite.conf")!r} ]]; then echo {str(dropin / "safe-fixup.sh")!r} > {str(loaded_exec)!r}; else echo "vendor" > {str(loaded_exec)!r}; fi\n'
    )
    systemctl.chmod(0o755)
    env = {
        **os.environ,
        'JAIL_SUBID_UNIT': str(unit),
        'JAIL_SUBID_DROPIN_DIR': str(dropin),
        'JAIL_SUBID_ETC': str(etc),
        'JAIL_SUBID_SYSTEMCTL': str(systemctl),
    }
    # First install writes drop-in, then daemon-reload fails
    assert subprocess.run(['/usr/bin/bash', '-c', podman._SUBID_HARDEN_SCRIPT], env=env).returncode != 0
    assert (dropin / 'safe-fixup.sh').is_file() and (dropin / '10-jail-safe-rewrite.conf').is_file()

    # Second run sees loaded ExecStart does not yet include safe-fixup.sh and retries daemon-reload
    subprocess.run(['/usr/bin/bash', '-c', podman._SUBID_HARDEN_SCRIPT], env=env, check=True)
    assert reload_log.read_text().splitlines() == ['daemon-reload']

    # Third run is idempotent (no extra reload)
    subprocess.run(['/usr/bin/bash', '-c', podman._SUBID_HARDEN_SCRIPT], env=env, check=True)
    assert reload_log.read_text().splitlines() == ['daemon-reload']

    # Execute safe-fixup.sh: appends newline to subuid, leaves subgid inode untouched, skips empty, refuses symlink
    gid_inode_before = subgid.stat().st_ino
    empty = etc / 'empty'
    empty.write_text('')
    subprocess.run(['/usr/bin/bash', str(dropin / 'safe-fixup.sh'), str(subuid), str(subgid), str(empty)], check=True)
    assert subuid.read_text() == 'core:100000:1000000\n'
    assert subgid.stat().st_ino == gid_inode_before
    assert empty.read_text() == ''
    link = etc / 'link'
    link.symlink_to(subuid)
    assert subprocess.run(['/usr/bin/bash', str(dropin / 'safe-fixup.sh'), str(link)]).returncode != 0

    # Upstream unit updated -> removes Jail drop-in and reloads
    unit.write_text('[Unit]\nDescription=fixed\n[Service]\nExecStart=/usr/libexec/podman/safe-subid\n')
    subprocess.run(['/usr/bin/bash', '-c', podman._SUBID_HARDEN_SCRIPT], env=env, check=True)
    assert not (dropin / 'safe-fixup.sh').exists() and not (dropin / '10-jail-safe-rewrite.conf').exists()
    assert reload_log.read_text().splitlines() == ['daemon-reload', 'daemon-reload']
