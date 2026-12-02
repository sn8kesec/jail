"""Podman resolves a mount's path again when it mounts it, after Jail's checks, so no running
Jail container may be able to write a folder on the way to anything a new container mounts (option 1: remove the
attacker's position)."""

import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def jail(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / 'containers'))
    names = ('cli', 'config', 'launcher', 'jail_env', 'paths', 'podman', 'install', 'network', 'profiles', 'policy')
    saved = {n: sys.modules.pop(n) for n in names if n in sys.modules}
    yield type('Jail', (), {n: importlib.import_module(n) for n in ('launcher', 'jail_env', 'paths')})
    for n in names:
        sys.modules.pop(n, None)
    sys.modules.update(saved)


def engine(mounts, label='jail.project', fail=False, calls=None, inspect_fails=0, gone=False):
    """A fake Podman with one running Jail container (under that label) that has these mounts. Its first
    inspect_fails inspections fail; with gone, it isn't listed any more after one has."""
    failures = [inspect_fails]

    def docker(*a, check=True, **k):
        if calls is not None:
            calls.append(a)
        if a[:2] == ('ps', '-q'):
            if fail:
                return subprocess.CompletedProcess(a, 125, stdout='', stderr='machine stopped')
            listed = a[-1] == f'label={label}' and not (gone and failures[0] < inspect_fails)
            return subprocess.CompletedProcess(a, 0, stdout='c1\n' if listed else '', stderr='')
        if a[:3] == ('container', 'inspect', 'c1'):
            if failures[0]:
                failures[0] -= 1
                return subprocess.CompletedProcess(a, 125, stdout='', stderr='no such container c1')
            return subprocess.CompletedProcess(
                a, 0, stdout=json.dumps([{'Id': 'c1', 'Name': '/other', 'Mounts': mounts}]), stderr=''
            )
        return subprocess.CompletedProcess(a, 0, stdout='', stderr='')

    return docker


def backed(docker):
    return importlib.import_module('engine').default_engine(runner=docker)


def check(jail, sources, docker):
    """Pass the launch gate with these (what, path[, writable]) sources, writable unless given, and let go."""
    jail.paths.launch_gate([(s[0], s[1], s[2] if len(s) > 2 else True) for s in sources], backed(docker)).close()


def bind(source, rw=True):
    return {'Type': 'bind', 'Source': str(source), 'Destination': '/workspace', 'RW': rw}


@pytest.fixture
def tree(tmp_path):
    outer = (tmp_path / 'outer').resolve()
    (outer / 'inner/deeper').mkdir(parents=True)
    (outer / 'file.txt').write_text('x')
    (tmp_path / 'elsewhere').mkdir()
    return outer


def test_a_folder_inside_a_running_writable_mount_is_refused(jail, tree):
    for label in ('jail.project', 'io.jail.env-project'):  # --temp runs and shared containers alike
        docker = engine([bind(tree)], label)
        for inside in (tree / 'inner', tree / 'inner/deeper', tree / 'file.txt'):
            with pytest.raises(ValueError, match=r'Project .* which the running container other can write'):
                check(jail, [('Project', inside)], docker)
            with pytest.raises(ValueError, match='can write'):
                check(jail, [('Input', inside, False)], docker)  # read-only mounts count too
        check(jail, [('Project', tree)], docker)  # the mounted folder itself: its parents are out of that agent's reach
        check(jail, [('Project', tree.parent / 'elsewhere')], docker)


def test_a_writable_folder_around_a_running_writable_mount_is_refused(jail, tree):
    """An outer project started beside a running inner one could rename the inner folder, so
    `podman inspect` would name a folder that's no longer the one mounted, and later checks would look there."""
    docker = engine([bind(tree / 'inner')])
    with pytest.raises(ValueError, match=r'Project .* contains .* which the running container other mounts writable'):
        check(jail, [('Project', tree)], docker)
    check(jail, [('Input', tree, False)], docker)  # read-only, it can't move anything
    check(jail, [('Project', tree / 'inner')], docker)  # the same folder again


@pytest.mark.parametrize('label', ['jail.project', 'io.jail.env-project'])
def test_a_writable_folder_cannot_cover_another_containers_managed_policy(jail, tree, label):
    policy = tree / 'file.txt'
    mount = {**bind(policy, rw=False), 'Destination': '/etc/claude-code/managed-settings.json'}
    docker = engine([mount], label)
    with pytest.raises(ValueError, match='contains the Claude managed settings file'):
        check(jail, [('Project', tree)], docker)
    check(jail, [('Input', tree, False)], docker)
    check(jail, [('Project', tree / 'inner')], docker)


def test_read_only_and_non_bind_mounts_dont_count(jail, tree):
    check(jail, [('Project', tree / 'inner')], engine([bind(tree, rw=False)]))
    check(jail, [('Project', tree / 'inner')], engine([{'Type': 'volume', 'Source': str(tree), 'RW': True}]))
    check(jail, [('Project', tree)], engine([bind(tree / 'inner', rw=False)]))


def test_a_symlink_on_the_way_still_counts_the_folder_it_leaves(jail, tree, tmp_path):
    """A path spelled through a writable mount reaches its target only while that agent leaves the symlink be."""
    (tree / 'link').symlink_to(tmp_path / 'elsewhere')
    with pytest.raises(ValueError, match='can write'):
        check(jail, [('Project', tree / 'link/sub')], engine([bind(tree)]))


def test_a_mount_this_host_cant_see_is_compared_by_spelling(jail, tree):
    """As with a Podman machine whose mount sources are paths inside the machine."""
    gone = tree.parent / 'not-here'
    with pytest.raises(ValueError, match='can write'):
        check(jail, [('Project', gone / 'a')], engine([bind(gone)]))
    with pytest.raises(ValueError, match='mounts writable'):
        check(jail, [('Project', tree.parent)], engine([bind(gone)]))
    check(jail, [('Project', tree)], engine([bind(gone)]))


def test_a_launch_that_cant_list_running_containers_doesnt_start(jail, tree):
    with pytest.raises(ValueError, match="Can't list running Jail containers"):
        check(jail, [('Project', tree)], engine([], fail=True))


def test_a_failed_inspect_fails_closed_unless_the_container_is_gone(jail, tree):
    """An inspect that fails must not read as "nothing running"."""
    with pytest.raises(ValueError, match="Can't inspect running Jail containers"):
        check(jail, [('Project', tree / 'inner')], engine([bind(tree)], inspect_fails=2))
    with pytest.raises(ValueError, match='can write'):  # the retry's answer is still checked
        check(jail, [('Project', tree / 'inner')], engine([bind(tree)], inspect_fails=1))
    check(jail, [('Project', tree / 'inner')], engine([bind(tree)], inspect_fails=1, gone=True))  # it stopped


def test_launches_are_serialized_from_the_check_until_the_container_runs(jail, tree, monkeypatch):
    """Two launches that both pass their checks before either container runs would put one inside the
    other unchecked. The gate holds one host-wide lock until the caller closes it."""
    import fcntl
    import threading

    gate = jail.paths.launch_gate([('Project', tree, True)], backed(engine([])))
    entered, blocked = threading.Event(), threading.Event()
    real_flock = jail.paths.fcntl.flock

    def probe_flock(file, flags):
        if threading.current_thread() is not threading.main_thread() and flags == fcntl.LOCK_EX:
            try:
                return real_flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                blocked.set()
        return real_flock(file, flags)

    monkeypatch.setattr(jail.paths.fcntl, 'flock', probe_flock)

    def second():
        try:
            jail.paths.launch_gate([('Project', tree / 'inner', True)], backed(engine([]))).close()
            entered.set()
        finally:
            blocked.set()

    thread = threading.Thread(target=second, daemon=True)
    try:
        thread.start()
        assert blocked.wait(5), 'the second launch neither blocked on launch_lock nor finished'
        assert not entered.is_set(), 'a second launch checked while the first was still starting'
    finally:
        gate.close()
    assert entered.wait(5), 'the second launch never went ahead'
    thread.join(5)


def test_temp_holds_the_gate_until_its_container_runs(jail, tree, monkeypatch):
    launcher = jail.launcher
    for name in ('engine', 'ensure_image'):
        monkeypatch.setattr(launcher, name, lambda *a, **k: None)
    monkeypatch.setattr(launcher, 'limits', lambda: {'memory': 1 << 30, 'pids': 64})
    monkeypatch.setattr(launcher, 'start_relay', lambda *a, **k: ('10.0.0.2', '10.0.0.254'))
    monkeypatch.setattr(launcher, 'stop_relay', lambda *a: None)
    gates, polls = [], []
    real = launcher.launch_gate
    monkeypatch.setattr(launcher, 'launch_gate', lambda *a: gates.append(real(*a)) or gates[-1])

    def docker(*a, **k):
        if a[:2] == ('ps', '-q') and any(str(w).startswith('name=') for w in a):
            polls.append(gates[0].closed)
            return subprocess.CompletedProcess(a, 0, stdout='c9\n' if len(polls) > 1 else '', stderr='')
        return subprocess.CompletedProcess(a, 0, stdout='', stderr='')

    monkeypatch.setattr(launcher, 'docker', docker)

    class Child:
        def __init__(self, command, **kw):
            self.waits = 0

        def wait(self, timeout=None):
            self.waits += 1
            if self.waits < 3:
                raise subprocess.TimeoutExpired('podman', timeout)
            assert gates[0].closed, 'the gate was still held after the container ran'
            return 0

    monkeypatch.setattr(launcher.subprocess, 'Popen', Child)
    monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(tree), '--temp'])
    assert launcher.main() == 0
    assert polls[:2] == [False, False]  # held while podman ps doesn't show it yet


def test_the_labels_listed_are_jails_own(jail):
    """The two labels Jail puts on running containers: shared ones (and sidecars), and --temp runs."""
    calls = []
    jail.paths.running_containers(backed(engine([], calls=calls)))
    listed = {c[-1] for c in calls if c[:2] == ('ps', '-q')}
    assert listed == {f'label={jail.jail_env.LABEL}', 'label=jail.project'}
    assert 'jail.project' in jail.launcher.plan('claude', ROOT / 'tests')['services']['agent']['labels']


def test_temp_refuses_a_project_or_input_inside_a_running_writable_mount(jail, tree, monkeypatch):
    launcher = jail.launcher
    for name in ('engine', 'ensure_image'):
        monkeypatch.setattr(launcher, name, lambda *a, **k: None)
    monkeypatch.setattr(launcher, 'limits', lambda: {'memory': 1 << 30, 'pids': 64})
    monkeypatch.setattr(launcher, 'start_relay', lambda *a, **k: pytest.fail('nothing may start'))
    monkeypatch.setattr(launcher.subprocess, 'Popen', lambda *a, **k: pytest.fail('nothing may start'))
    calls = []
    monkeypatch.setattr(launcher, 'docker', engine([bind(tree)], calls=calls))
    for words, what in (
        ([str(tree / 'inner')], 'Project'),
        ([str(tree.parent / 'elsewhere'), '--input', str(tree / 'inner')], 'Input'),
    ):
        monkeypatch.setattr(sys, 'argv', ['jail', 'claude', words[0], '--temp', *words[1:]])
        with pytest.raises(ValueError, match=f'{what} .* can write'):
            launcher.main()
    assert not [c for c in calls if c[:1] in (('volume',), ('run',))]  # refused before anything was created


def test_the_shared_container_refuses_a_project_inside_a_running_writable_mount(jail, tree, monkeypatch):
    env = jail.jail_env
    state = Path.home() / '.local/share/jail/env-projects'
    state.mkdir(parents=True)
    project = tree / 'inner'
    running = engine([bind(tree)], env.LABEL)

    def docker(*a, **k):
        if a[:1] in (('run',), ('network',)):
            pytest.fail(f'nothing may start: {a}')
        return running(*a, **k)

    monkeypatch.setattr(env, 'docker', docker)
    monkeypatch.setattr(env, 'engine', lambda: None)
    monkeypatch.setattr(env, 'stopped', lambda n: True)
    monkeypatch.setattr(env, 'inspect', lambda n: None)
    with pytest.raises(ValueError, match='Project .* which the running container other can write'):
        env.start(project, state)
    provider = tree / 'provider.json'
    provider.write_text('{}')
    files = {'/run/provider-env.json': {'source': str(provider), 'sha256': ''}}
    with pytest.raises(ValueError, match='Configuration input .* can write'):
        env.start(tree.parent / 'elsewhere', state, files=files)


def test_a_folder_swapped_before_the_gate_is_caught_under_it(jail, tree, tmp_path):
    """An agent of a container that exits before the gate lists containers could already have swapped a
    folder on the way to a checked source. Under the gate nothing can swap any more, so the source must still
    resolve to itself, outside Jail's state."""
    source = tree / 'inner/deeper'  # checked and recorded resolved, like every planned source
    state = jail.paths.data_dir()
    state.mkdir(parents=True)
    (state / 'deeper').mkdir()
    (tree / 'inner').rename(tmp_path / 'moved')
    (tree / 'inner').symlink_to(state)  # the swap: now leads into Jail's host-only state
    with pytest.raises(ValueError, match='changed after Jail checked it'):
        check(jail, [('Input', source, False)], engine([]))


def test_a_failed_temp_start_keeps_the_gate_until_its_cleanup_ran(jail, tree, monkeypatch):
    """A start that fails half way may still be starting; another launch may check only once it's
    removed."""
    launcher = jail.launcher
    for name in ('engine', 'ensure_image'):
        monkeypatch.setattr(launcher, name, lambda *a, **k: None)
    monkeypatch.setattr(launcher, 'limits', lambda: {'memory': 1 << 30, 'pids': 64})
    monkeypatch.setattr(launcher, 'start_relay', lambda *a, **k: ('10.0.0.2', '10.0.0.254'))
    monkeypatch.setattr(launcher, 'stop_relay', lambda *a: None)
    gates, held = [], []
    real = launcher.launch_gate
    monkeypatch.setattr(launcher, 'launch_gate', lambda *a: gates.append(real(*a)) or gates[-1])

    def docker(*a, **k):
        if a[:1] == ('rm',):
            held.append(not gates[0].closed)
        if a[:2] == ('ps', '-q') and any(str(w).startswith('name=') for w in a):
            raise subprocess.TimeoutExpired('podman ps', 120)  # the poll fails while the container starts
        return subprocess.CompletedProcess(a, 0, stdout='', stderr='')

    monkeypatch.setattr(launcher, 'docker', docker)
    monkeypatch.setattr(launcher.subprocess, 'Popen', lambda *a, **k: object())
    monkeypatch.setattr(sys, 'argv', ['jail', 'claude', str(tree), '--temp'])
    with pytest.raises(subprocess.TimeoutExpired):
        launcher.main()
    assert held == [True] and gates[0].closed  # held while its container was removed, then let go
